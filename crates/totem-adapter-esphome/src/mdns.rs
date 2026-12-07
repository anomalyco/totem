//! Pure parser for ESPHome nodes advertised over mDNS as `_esphomelib._tcp.local.`.
//!
//! An mDNS browser (the discovery crate, or any other) resolves an advertisement to an
//! instance name, a port, a set of addresses and the TXT strings. [`EsphomeMdnsAdvert`]
//! carries exactly that, and [`DiscoveredEsphomeNode::from_advert`] turns it into a typed,
//! validated node record that a hub can wire to its own [`crate::TcpEsphomeConnector`]
//! and owned path prefix, one per node.
//!
//! Nothing here opens a socket. The rules:
//!
//! - only advertisements of `_esphomelib._tcp.local.` are accepted;
//! - only local addresses are kept: RFC 1918 and loopback IPv4, IPv4 link-local except the
//!   cloud metadata address `169.254.169.254`, IPv6 loopback, unique-local (`fc00::/7`)
//!   and link-local (`fe80::/10`), and IPv4-mapped forms of those. A node advertising only
//!   public or otherwise unroutable addresses is refused;
//! - TXT keys are case-insensitive and the first occurrence wins (RFC 6763 section 6.4);
//!   strings, keys and values are size-capped and control characters are dropped;
//! - `api_encryption` names the Noise protocol the node requires; any other value is
//!   reported as unsupported rather than guessed at.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use totem_adapter_sdk::http::EgressPolicy;

use crate::framing::TcpEsphomeConnector;
use crate::schemas::sanitize_path_segment;

/// The DNS-SD service type ESPHome nodes advertise.
pub const ESPHOME_MDNS_SERVICE: &str = "_esphomelib._tcp.local.";

/// The Noise protocol name ESPHome advertises in `api_encryption`.
pub const ESPHOME_NOISE_PROTOCOL: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";

/// Largest TXT record accepted, in bytes of RDATA.
pub const MAX_TXT_BYTES: usize = 8 * 1024;

/// Most TXT strings kept from one record.
pub const MAX_TXT_STRINGS: usize = 64;

/// Longest TXT value kept, in characters.
pub const MAX_TXT_VALUE_CHARS: usize = 160;

/// Longest node name accepted, in bytes (one DNS label).
pub const MAX_NODE_NAME_BYTES: usize = 63;

/// Why an advertisement was not turned into a node record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MdnsError {
    /// The advertisement is for another service type.
    #[error("not an ESPHome advertisement: service type '{0}'")]
    WrongService(String),
    /// The instance name is empty, too long or not printable.
    #[error("the advertisement has no usable instance name")]
    InvalidInstance,
    /// The advertisement carries no local address.
    #[error("the advertisement has no local address")]
    NoLocalAddress,
    /// The TXT record is malformed or oversized.
    #[error("malformed TXT record: {0}")]
    MalformedTxt(&'static str),
}

/// TXT key/value pairs of one advertisement, keys lowercased, first occurrence kept.
///
/// A key present without `=` (a boolean attribute) maps to an empty value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxtRecords(BTreeMap<String, String>);

impl TxtRecords {
    /// Parses TXT strings as an mDNS library hands them over, one `key=value` per string.
    ///
    /// Strings with an empty key or a key that starts with `=` are ignored, as RFC 6763
    /// says; at most [`MAX_TXT_STRINGS`] strings are read.
    pub fn from_strings<I, S>(strings: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut out = BTreeMap::new();
        for raw in strings.into_iter().take(MAX_TXT_STRINGS) {
            let raw = raw.as_ref();
            let raw = &raw[..raw.len().min(255)];
            let (key, value) = match raw.iter().position(|byte| *byte == b'=') {
                Some(at) => (&raw[..at], Some(&raw[at + 1..])),
                None => (raw, None),
            };
            if key.is_empty() || !key.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
                continue;
            }
            let key = String::from_utf8_lossy(key).to_ascii_lowercase();
            let value = value.map(clean_text).unwrap_or_default();
            out.entry(key).or_insert(value);
        }
        Self(out)
    }

    /// Parses raw TXT RDATA: a sequence of length-prefixed strings.
    pub fn from_rdata(rdata: &[u8]) -> Result<Self, MdnsError> {
        if rdata.len() > MAX_TXT_BYTES {
            return Err(MdnsError::MalformedTxt("TXT record is larger than 8 KiB"));
        }
        let mut strings = Vec::new();
        let mut rest = rdata;
        while let Some((&len, tail)) = rest.split_first() {
            let len = usize::from(len);
            if tail.len() < len {
                return Err(MdnsError::MalformedTxt("TXT string runs past the record"));
            }
            if len > 0 {
                strings.push(&tail[..len]);
            }
            rest = &tail[len..];
        }
        Ok(Self::from_strings(strings))
    }

    /// The value of `key` (case-insensitive), when present and not empty.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }

    /// `true` when `key` is present, even without a value.
    pub fn contains(&self, key: &str) -> bool {
        self.0.contains_key(&key.to_ascii_lowercase())
    }

    /// Number of distinct keys.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// `true` when no key was read.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Lossy UTF-8, control characters dropped, trimmed and capped.
fn clean_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_TXT_VALUE_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// One resolved advertisement, as an mDNS browser reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsphomeMdnsAdvert {
    /// Service type the instance was found under (`_esphomelib._tcp.local.`).
    pub service_type: String,
    /// Instance name: the node's name, the first label of the service instance.
    pub instance: String,
    /// Advertised port (`0` means the default `6053`).
    pub port: u16,
    /// Resolved addresses.
    pub addresses: Vec<IpAddr>,
    /// TXT records.
    pub txt: TxtRecords,
}

/// What a node says about encrypting its native API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiEncryption {
    /// No `api_encryption` key: the node speaks plaintext.
    None,
    /// The node requires `Noise_NNpsk0_25519_ChaChaPoly_SHA256` with a pre-shared key.
    Noise,
    /// The node names an encryption this Adapter does not speak.
    Unsupported,
}

/// A validated ESPHome node found over mDNS, ready to be connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredEsphomeNode {
    /// Node name as advertised (the instance label), used to pin the Noise peer name.
    pub name: String,
    /// The local address chosen for the node (IPv4 preferred).
    pub address: IpAddr,
    /// Native API port.
    pub port: u16,
    /// MAC address, twelve lowercase hex digits, when advertised and well formed.
    pub mac: Option<String>,
    /// ESPHome firmware version.
    pub version: Option<String>,
    /// Board identifier (for example `esp32dev`).
    pub board: Option<String>,
    /// Platform (for example `ESP32`).
    pub platform: Option<String>,
    /// Friendly display name.
    pub friendly_name: Option<String>,
    /// Network type (`wifi` or `ethernet`).
    pub network: Option<String>,
    /// What the node requires for encryption.
    pub encryption: ApiEncryption,
    /// `true` when the node can be given an encryption key even if it does not require one.
    pub encryption_supported: bool,
}

impl DiscoveredEsphomeNode {
    /// Validates one advertisement into a node record.
    pub fn from_advert(advert: &EsphomeMdnsAdvert) -> Result<Self, MdnsError> {
        if !is_esphome_service(&advert.service_type) {
            return Err(MdnsError::WrongService(clean_text(
                advert.service_type.as_bytes(),
            )));
        }
        let name = node_name(&advert.instance).ok_or(MdnsError::InvalidInstance)?;
        let address = pick_local_address(&advert.addresses).ok_or(MdnsError::NoLocalAddress)?;
        let port = if advert.port == 0 {
            crate::DEFAULT_ESPHOME_PORT
        } else {
            advert.port
        };
        let txt = &advert.txt;
        let encryption = match txt.get("api_encryption") {
            None => ApiEncryption::None,
            Some(value) if value.eq_ignore_ascii_case(ESPHOME_NOISE_PROTOCOL) => {
                ApiEncryption::Noise
            }
            Some(_) => ApiEncryption::Unsupported,
        };
        let encryption_supported = encryption == ApiEncryption::Noise
            || txt
                .get("api_encryption_supported")
                .is_some_and(|value| value.eq_ignore_ascii_case(ESPHOME_NOISE_PROTOCOL));
        Ok(Self {
            name,
            address,
            port,
            mac: txt.get("mac").and_then(normalize_mac),
            version: txt.get("version").map(str::to_string),
            board: txt.get("board").map(str::to_string),
            platform: txt.get("platform").map(str::to_string),
            friendly_name: txt.get("friendly_name").map(str::to_string),
            network: txt.get("network").map(str::to_string),
            encryption,
            encryption_supported,
        })
    }

    /// `true` when connecting needs a Noise pre-shared key.
    pub fn requires_encryption_key(&self) -> bool {
        self.encryption == ApiEncryption::Noise
    }

    /// A stable owned path prefix for this node when a hub runs one Adapter per node:
    /// `/esphome/<node>`, keyed by MAC when known so a renamed node keeps its place.
    pub fn suggested_prefix(&self) -> String {
        let segment = match &self.mac {
            Some(mac) => format!("{}-{}", sanitize_path_segment(&self.name), &mac[6..]),
            None => sanitize_path_segment(&self.name),
        };
        format!("/esphome/{segment}")
    }

    /// A TCP connector for this node under `egress`, pinned to the advertised node name.
    ///
    /// The connector still checks `egress` itself when it connects; a hub adds the Noise
    /// key with [`TcpEsphomeConnector::with_noise_psk`] when [`Self::requires_encryption_key`].
    pub fn connector(&self, egress: EgressPolicy) -> TcpEsphomeConnector {
        TcpEsphomeConnector::new(self.address.to_string(), egress)
            .with_port(self.port)
            .with_expected_node_name(self.name.clone())
    }
}

/// `true` for `_esphomelib._tcp.local` with or without the trailing dot, any case.
pub fn is_esphome_service(service_type: &str) -> bool {
    service_type
        .trim()
        .trim_end_matches('.')
        .eq_ignore_ascii_case(ESPHOME_MDNS_SERVICE.trim_end_matches('.'))
}

/// The node name in an instance name or full service instance name
/// (`attic-node._esphomelib._tcp.local.` gives `attic-node`).
pub fn node_name(instance: &str) -> Option<String> {
    let trimmed = instance.trim().trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    let suffix = format!(".{}", ESPHOME_MDNS_SERVICE.trim_end_matches('.'));
    let label = if lower.ends_with(&suffix) {
        &trimmed[..trimmed.len() - suffix.len()]
    } else {
        trimmed
    };
    let label = label.trim();
    if label.is_empty()
        || label.len() > MAX_NODE_NAME_BYTES
        || label
            .chars()
            .any(|ch| ch.is_control() || ch == '.' || ch == '/')
    {
        return None;
    }
    Some(label.to_string())
}

/// Normalizes a MAC to twelve lowercase hex digits; `None` for anything else.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let digits: String = raw
        .chars()
        .filter(|ch| !matches!(ch, ':' | '-' | '.'))
        .collect();
    if digits.len() != 12 || !digits.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    if digits.chars().all(|ch| ch == '0') || digits.eq_ignore_ascii_case("ffffffffffff") {
        return None;
    }
    Some(digits.to_ascii_lowercase())
}

/// `true` for an address a home node may legitimately advertise; see the module docs.
pub fn is_local_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_local_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_local_v4(mapped);
            }
            is_local_v6(v6)
        }
    }
}

fn is_local_v4(v4: Ipv4Addr) -> bool {
    if v4 == Ipv4Addr::new(169, 254, 169, 254) {
        return false;
    }
    v4.is_private() || v4.is_loopback() || v4.is_link_local()
}

fn is_local_v6(v6: Ipv6Addr) -> bool {
    let first = v6.segments()[0];
    v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

/// The first local IPv4 address, else the first local IPv6 address.
fn pick_local_address(addresses: &[IpAddr]) -> Option<IpAddr> {
    let local = addresses.iter().copied().filter(|ip| is_local_address(*ip));
    let mut v6 = None;
    for ip in local {
        match ip {
            IpAddr::V4(_) => return Some(ip),
            IpAddr::V6(_) => {
                v6.get_or_insert(ip);
            }
        }
    }
    v6
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rdata(strings: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for s in strings {
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    fn advert(addresses: &[&str], txt: &[&str]) -> EsphomeMdnsAdvert {
        EsphomeMdnsAdvert {
            service_type: "_esphomelib._tcp.local.".to_string(),
            instance: "attic-node".to_string(),
            port: 6053,
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
            txt: TxtRecords::from_rdata(&rdata(txt)).unwrap(),
        }
    }

    #[test]
    fn a_typical_encrypted_node_parses_into_a_typed_record() {
        let node = DiscoveredEsphomeNode::from_advert(&advert(
            &["fe80::1", "192.168.1.40"],
            &[
                "friendly_name=Attic Node",
                "version=2026.11.0",
                "mac=a0b1c2d3e4f5",
                "platform=ESP32",
                "board=esp32dev",
                "network=wifi",
                "api_encryption=Noise_NNpsk0_25519_ChaChaPoly_SHA256",
            ],
        ))
        .unwrap();
        assert_eq!(node.name, "attic-node");
        assert_eq!(node.address, "192.168.1.40".parse::<IpAddr>().unwrap());
        assert_eq!(node.port, 6053);
        assert_eq!(node.mac.as_deref(), Some("a0b1c2d3e4f5"));
        assert_eq!(node.version.as_deref(), Some("2026.11.0"));
        assert_eq!(node.board.as_deref(), Some("esp32dev"));
        assert_eq!(node.platform.as_deref(), Some("ESP32"));
        assert_eq!(node.friendly_name.as_deref(), Some("Attic Node"));
        assert_eq!(node.network.as_deref(), Some("wifi"));
        assert_eq!(node.encryption, ApiEncryption::Noise);
        assert!(node.encryption_supported);
        assert!(node.requires_encryption_key());
        assert_eq!(node.suggested_prefix(), "/esphome/attic-node-d3e4f5");
        let connector = node.connector(EgressPolicy::local_only(["192.168.0.0/16"]));
        assert_eq!(connector.port(), 6053);
    }

    #[test]
    fn a_plaintext_node_with_a_mapped_address_and_default_port_parses() {
        let mut ad = advert(
            &["::ffff:10.0.0.7"],
            &["mac=A0:B1:C2:D3:E4:F5", "version=2025.12.1"],
        );
        ad.port = 0;
        ad.instance = "Kitchen-Plug._esphomelib._tcp.local.".to_string();
        let node = DiscoveredEsphomeNode::from_advert(&ad).unwrap();
        assert_eq!(node.name, "Kitchen-Plug");
        assert_eq!(node.port, crate::DEFAULT_ESPHOME_PORT);
        assert_eq!(node.mac.as_deref(), Some("a0b1c2d3e4f5"));
        assert_eq!(node.encryption, ApiEncryption::None);
        assert!(!node.encryption_supported);
        assert!(!node.requires_encryption_key());
    }

    #[test]
    fn encryption_support_without_requirement_is_reported() {
        let node = DiscoveredEsphomeNode::from_advert(&advert(
            &["10.1.2.3"],
            &["api_encryption_supported=Noise_NNpsk0_25519_ChaChaPoly_SHA256"],
        ))
        .unwrap();
        assert_eq!(node.encryption, ApiEncryption::None);
        assert!(node.encryption_supported);

        let node = DiscoveredEsphomeNode::from_advert(&advert(
            &["10.1.2.3"],
            &["api_encryption=Some_Future_Protocol"],
        ))
        .unwrap();
        assert_eq!(node.encryption, ApiEncryption::Unsupported);
        assert!(!node.requires_encryption_key());
    }

    #[test]
    fn only_local_addresses_are_accepted() {
        for local in [
            "10.0.0.1",
            "172.16.5.4",
            "172.31.255.254",
            "192.168.0.10",
            "127.0.0.1",
            "169.254.10.20",
            "::1",
            "fd12:3456::1",
            "fe80::abcd",
            "::ffff:192.168.1.2",
        ] {
            assert!(
                is_local_address(local.parse().unwrap()),
                "{local} should be local"
            );
        }
        for remote in [
            "8.8.8.8",
            "172.32.0.1",
            "100.64.0.1",
            "192.0.2.10",
            "169.254.169.254",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.251",
            "2001:4860::8888",
            "ff02::fb",
            "::",
            "::ffff:8.8.8.8",
            "::ffff:169.254.169.254",
        ] {
            assert!(
                !is_local_address(remote.parse().unwrap()),
                "{remote} must not be local"
            );
        }
        assert_eq!(
            DiscoveredEsphomeNode::from_advert(&advert(&["8.8.8.8", "169.254.169.254"], &[])),
            Err(MdnsError::NoLocalAddress)
        );
        assert_eq!(
            DiscoveredEsphomeNode::from_advert(&advert(&[], &[])),
            Err(MdnsError::NoLocalAddress)
        );
        // A public address next to a private one is skipped, not chosen.
        let node =
            DiscoveredEsphomeNode::from_advert(&advert(&["8.8.8.8", "fd00::5", "10.9.8.7"], &[]))
                .unwrap();
        assert_eq!(node.address, "10.9.8.7".parse::<IpAddr>().unwrap());
        let node =
            DiscoveredEsphomeNode::from_advert(&advert(&["2001:db8::1", "fd00::5"], &[])).unwrap();
        assert_eq!(node.address, "fd00::5".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn other_services_and_bad_instance_names_are_refused() {
        let mut ad = advert(&["10.0.0.2"], &[]);
        ad.service_type = "_hap._tcp.local.".to_string();
        assert!(matches!(
            DiscoveredEsphomeNode::from_advert(&ad),
            Err(MdnsError::WrongService(_))
        ));
        assert!(is_esphome_service("_ESPHOMELIB._tcp.local"));
        assert!(is_esphome_service(" _esphomelib._tcp.local. "));
        assert!(!is_esphome_service("_esphomelib._udp.local."));

        let too_long = "n".repeat(64);
        for bad in ["", "   ", "a.b", "x/y", "bad\u{0}name", too_long.as_str()] {
            let mut ad = advert(&["10.0.0.2"], &[]);
            ad.instance = bad.to_string();
            assert_eq!(
                DiscoveredEsphomeNode::from_advert(&ad),
                Err(MdnsError::InvalidInstance),
                "{bad:?}"
            );
        }
        assert_eq!(
            node_name("garage._esphomelib._tcp.local."),
            Some("garage".to_string())
        );
        assert_eq!(node_name("._esphomelib._tcp.local."), None);
    }

    #[test]
    fn txt_parsing_follows_rfc_6763() {
        let txt = TxtRecords::from_rdata(&rdata(&[
            "MAC=001122334455",
            "mac=ffffffffffff",
            "=orphan",
            "flag",
            "version=",
            "friendly_name=  Spaced\u{7}Name  ",
        ]))
        .unwrap();
        // Case-insensitive keys, first occurrence wins.
        assert_eq!(txt.get("mac"), Some("001122334455"));
        assert_eq!(txt.get("Mac"), Some("001122334455"));
        // A boolean attribute is present without a value; an empty value reads as absent.
        assert!(txt.contains("flag"));
        assert_eq!(txt.get("flag"), None);
        assert_eq!(txt.get("version"), None);
        // Control characters are dropped and values trimmed.
        assert_eq!(txt.get("friendly_name"), Some("SpacedName"));
        assert!(!txt.contains(""));
        assert_eq!(txt.len(), 4);
        assert!(TxtRecords::default().is_empty());
    }

    #[test]
    fn malformed_and_oversized_txt_is_rejected_without_panicking() {
        // A length byte that runs past the record.
        assert!(TxtRecords::from_rdata(&[5, b'a', b'b']).is_err());
        // Oversized record.
        assert!(TxtRecords::from_rdata(&vec![0u8; MAX_TXT_BYTES + 1]).is_err());
        // Zero-length strings are skipped.
        assert!(TxtRecords::from_rdata(&[0, 0, 0]).unwrap().is_empty());
        // Overlong values are capped.
        let long = format!("friendly_name={}", "x".repeat(200));
        let txt = TxtRecords::from_rdata(&rdata(&[&long])).unwrap();
        assert_eq!(
            txt.get("friendly_name").unwrap().chars().count(),
            MAX_TXT_VALUE_CHARS
        );
        // Invalid UTF-8 values are replaced; non-printable keys are dropped.
        let txt = TxtRecords::from_strings([&b"board=\xff\xfe"[..], &b"\x01key=v"[..]]);
        assert!(txt.get("board").is_some());
        assert_eq!(txt.len(), 1);
        // Too many strings: only the first MAX_TXT_STRINGS are read.
        let many: Vec<String> = (0..200).map(|i| format!("k{i}=v")).collect();
        assert_eq!(TxtRecords::from_strings(&many).len(), MAX_TXT_STRINGS);

        // Deterministic pseudo-random RDATA never panics.
        let mut seed: u32 = 0x1234_5678;
        for len in 0..300usize {
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                bytes.push((seed >> 24) as u8);
            }
            let _ = TxtRecords::from_rdata(&bytes);
        }
    }

    #[test]
    fn macs_are_normalized_or_dropped() {
        assert_eq!(
            normalize_mac("A0:B1:C2:D3:E4:F5").as_deref(),
            Some("a0b1c2d3e4f5")
        );
        assert_eq!(
            normalize_mac("a0-b1-c2-d3-e4-f5").as_deref(),
            Some("a0b1c2d3e4f5")
        );
        assert_eq!(
            normalize_mac("a0b1.c2d3.e4f5").as_deref(),
            Some("a0b1c2d3e4f5")
        );
        assert_eq!(normalize_mac("a0b1c2d3e4"), None);
        assert_eq!(normalize_mac("zzb1c2d3e4f5"), None);
        assert_eq!(normalize_mac("000000000000"), None);
        assert_eq!(normalize_mac("FFFFFFFFFFFF"), None);
        assert_eq!(normalize_mac(""), None);
    }
}
