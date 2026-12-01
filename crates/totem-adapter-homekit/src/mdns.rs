//! Clean-room mDNS `_hap._tcp` TXT record builder and pluggable `Advertiser` trait.
//!
//! Implements HAP R2 Section 6.4 (Table 6-7) Bonjour / DNS-SD service advertisement
//! without requiring external C libraries or multicast sockets during tests.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use parking_lot::RwLock;
use sha2::{Digest, Sha512};
use thiserror::Error;
use tokio::net::UdpSocket;

/// Standard DNS-SD service type for HAP-IP accessories.
pub const HAP_MDNS_SERVICE_TYPE: &str = "_hap._tcp.local.";

/// HAP Accessory Category Identifier for a Bridge (HAP R2 Table 13-1).
pub const HAP_CATEGORY_BRIDGE: u16 = 2;

/// Standard mDNS multicast IPv4 address (`224.0.0.251:5353`).
pub const MDNS_MULTICAST_V4: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);

/// Errors emitted by `Advertiser` implementations.
#[derive(Debug, Error)]
pub enum AdvertiserError {
    #[error("mDNS I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid mDNS label or record: {0}")]
    InvalidRecord(String),
}

/// Complete HAP `_hap._tcp` service advertisement descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HapServiceAdvertisement {
    /// Human-readable Bonjour instance name (e.g. `"Totem Bridge"`).
    pub instance_name: String,
    /// Hostname advertised in the SRV record (e.g. `"totem-bridge.local."`).
    pub host_name: String,
    /// TCP port where the HAP-IP HTTP server is listening.
    pub port: u16,
    /// HAP Device ID (`XX:XX:XX:XX:XX:XX`), TXT key `id`.
    pub device_id: String,
    /// Model name, TXT key `md`.
    pub model: String,
    /// Configuration number (`c#`, 1..=65535; increments on accessory database changes).
    pub config_number: u32,
    /// State number (`s#`, typically 1).
    pub state_number: u32,
    /// Feature flags (`ff`, 0 for HAP-IP without MFi software auth).
    pub feature_flags: u8,
    /// Status flags (`sf`: `1` = unpaired/discoverable, `0` = paired).
    pub status_flags: u8,
    /// Accessory Category Identifier (`ci`, `2` = Bridge).
    pub category_id: u16,
    /// HAP protocol version (`pv`, `"1.1"`).
    pub protocol_version: String,
    /// Optional 4-character alphanumeric Setup ID used to compute Setup Hash (`sh`).
    pub setup_id: Option<String>,
}

impl HapServiceAdvertisement {
    /// Computes the HAP Setup Hash (`sh`): Base64 of the first 4 bytes of `SHA-512(setup_id || device_id)`.
    pub fn setup_hash(&self) -> Option<String> {
        let setup_id = self.setup_id.as_deref()?;
        let mut hasher = Sha512::new();
        hasher.update(setup_id.as_bytes());
        hasher.update(self.device_id.as_bytes());
        let digest = hasher.finalize();
        Some(BASE64_STANDARD.encode(&digest[..4]))
    }

    /// Builds the ordered HAP `_hap._tcp` TXT key-value map per HAP R2 Table 6-7.
    pub fn txt_records(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert("c#".to_string(), self.config_number.to_string());
        map.insert("ff".to_string(), self.feature_flags.to_string());
        map.insert("id".to_string(), self.device_id.clone());
        map.insert("md".to_string(), self.model.clone());
        map.insert("pv".to_string(), self.protocol_version.clone());
        map.insert("s#".to_string(), self.state_number.to_string());
        map.insert("sf".to_string(), self.status_flags.to_string());
        map.insert("ci".to_string(), self.category_id.to_string());
        if let Some(sh) = self.setup_hash() {
            map.insert("sh".to_string(), sh);
        }
        map
    }

    /// Encodes the TXT record payload in RFC 1035 / RFC 6763 length-prefixed character-string wire format.
    pub fn encode_txt_rdata(&self) -> Result<Vec<u8>, AdvertiserError> {
        let mut out = Vec::new();
        for (k, v) in self.txt_records() {
            let entry = format!("{k}={v}");
            if entry.len() > 255 {
                return Err(AdvertiserError::InvalidRecord(format!(
                    "TXT entry '{k}' exceeds 255 bytes"
                )));
            }
            out.push(entry.len() as u8);
            out.extend_from_slice(entry.as_bytes());
        }
        Ok(out)
    }

    /// Encodes a clean-room RFC 6762 / RFC 6763 mDNS response packet advertising
    /// PTR (`_hap._tcp.local.`), SRV, and TXT records (TTL = `ttl_secs`, 0 for goodbye).
    pub fn encode_mdns_announcement(&self, ttl_secs: u32) -> Result<Vec<u8>, AdvertiserError> {
        let service_name = HAP_MDNS_SERVICE_TYPE;
        let instance_fqdn = format!("{}.{service_name}", self.instance_name);
        let txt_rdata = self.encode_txt_rdata()?;

        let mut pkt = Vec::with_capacity(256);
        // DNS Header (12 bytes): ID=0, Flags=0x8400 (Response + Authoritative), ANCOUNT=3
        pkt.extend_from_slice(&[0x00, 0x00]); // ID
        pkt.extend_from_slice(&[0x84, 0x00]); // QR=1, AA=1
        pkt.extend_from_slice(&[0x00, 0x00]); // QDCOUNT
        pkt.extend_from_slice(&[0x00, 0x03]); // ANCOUNT = PTR + SRV + TXT
        pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT

        // 1. PTR record: _hap._tcp.local. -> <instance>._hap._tcp.local.
        let ptr_rdata = encode_dns_name(&instance_fqdn)?;
        push_rr(&mut pkt, service_name, 12, 0x0001, ttl_secs, &ptr_rdata)?;

        // 2. SRV record: <instance>._hap._tcp.local. -> priority(0) weight(0) port target
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        srv_rdata.extend_from_slice(&self.port.to_be_bytes());
        srv_rdata.extend_from_slice(&encode_dns_name(&self.host_name)?);
        push_rr(&mut pkt, &instance_fqdn, 33, 0x8001, ttl_secs, &srv_rdata)?;

        // 3. TXT record: <instance>._hap._tcp.local. -> TXT rdata
        push_rr(&mut pkt, &instance_fqdn, 16, 0x8001, ttl_secs, &txt_rdata)?;

        Ok(pkt)
    }
}

fn encode_dns_name(name: &str) -> Result<Vec<u8>, AdvertiserError> {
    let trimmed = name.trim_end_matches('.');
    let mut out = Vec::new();
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AdvertiserError::InvalidRecord(format!(
                "invalid DNS label '{label}' in '{name}'"
            )));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

fn push_rr(
    pkt: &mut Vec<u8>,
    owner: &str,
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdata: &[u8],
) -> Result<(), AdvertiserError> {
    if rdata.len() > u16::MAX as usize {
        return Err(AdvertiserError::InvalidRecord(
            "RDATA exceeds 65535 bytes".to_string(),
        ));
    }
    pkt.extend_from_slice(&encode_dns_name(owner)?);
    pkt.extend_from_slice(&rtype.to_be_bytes());
    pkt.extend_from_slice(&rclass.to_be_bytes());
    pkt.extend_from_slice(&ttl.to_be_bytes());
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(rdata);
    Ok(())
}

/// Pluggable service advertiser trait for `_hap._tcp` discovery.
#[async_trait]
pub trait Advertiser: Send + Sync + 'static {
    /// Publishes or updates the HAP service advertisement (e.g. on boot, pairing change, or `c#` bump).
    async fn publish(&self, ad: HapServiceAdvertisement) -> Result<(), AdvertiserError>;

    /// Unpublishes the service (e.g. mDNS goodbye packet on clean shutdown).
    async fn unpublish(&self) -> Result<(), AdvertiserError>;
}

/// Zero-socket in-memory `Advertiser` for deterministic testing and inspection.
#[derive(Debug, Default)]
pub struct InMemoryAdvertiser {
    history: RwLock<Vec<HapServiceAdvertisement>>,
    unpublished: RwLock<bool>,
}

impl InMemoryAdvertiser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recently published advertisement, if any.
    pub fn latest(&self) -> Option<HapServiceAdvertisement> {
        self.history.read().last().cloned()
    }

    /// Returns all published advertisements in chronological order.
    pub fn history(&self) -> Vec<HapServiceAdvertisement> {
        self.history.read().clone()
    }

    /// Returns `true` if `unpublish()` was called since the last `publish()`.
    pub fn is_unpublished(&self) -> bool {
        *self.unpublished.read()
    }
}

#[async_trait]
impl Advertiser for InMemoryAdvertiser {
    async fn publish(&self, ad: HapServiceAdvertisement) -> Result<(), AdvertiserError> {
        self.history.write().push(ad);
        *self.unpublished.write() = false;
        Ok(())
    }

    async fn unpublish(&self) -> Result<(), AdvertiserError> {
        *self.unpublished.write() = true;
        Ok(())
    }
}

/// Clean-room UDP mDNS announcement hook transmitting RFC 6762/6763 PTR/SRV/TXT packets.
///
/// Defaults to `224.0.0.251:5353` for real LAN discovery; configurable to any UDP target.
pub struct UdpMdnsAdvertiser {
    target: SocketAddr,
    ttl_secs: u32,
    last: RwLock<Option<HapServiceAdvertisement>>,
}

impl UdpMdnsAdvertiser {
    /// Creates an advertiser targeting standard IPv4 mDNS multicast (`224.0.0.251:5353`).
    pub fn multicast_v4() -> Self {
        Self {
            target: SocketAddr::V4(MDNS_MULTICAST_V4),
            ttl_secs: 4500,
            last: RwLock::new(None),
        }
    }

    /// Creates an advertiser targeting a custom UDP address.
    pub fn with_target(target: SocketAddr, ttl_secs: u32) -> Self {
        Self {
            target,
            ttl_secs,
            last: RwLock::new(None),
        }
    }

    async fn send_packet(&self, packet: &[u8]) -> Result<(), AdvertiserError> {
        let bind_addr = match self.target {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.send_to(packet, self.target).await?;
        Ok(())
    }
}

#[async_trait]
impl Advertiser for UdpMdnsAdvertiser {
    async fn publish(&self, ad: HapServiceAdvertisement) -> Result<(), AdvertiserError> {
        let pkt = ad.encode_mdns_announcement(self.ttl_secs)?;
        *self.last.write() = Some(ad);
        self.send_packet(&pkt).await
    }

    async fn unpublish(&self) -> Result<(), AdvertiserError> {
        let last = self.last.read().clone();
        if let Some(ad) = last {
            let goodbye = ad.encode_mdns_announcement(0)?;
            self.send_packet(&goodbye).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_record_builder_contains_required_hap_fields() {
        let ad = HapServiceAdvertisement {
            instance_name: "Totem Bridge".to_string(),
            host_name: "totem-bridge.local.".to_string(),
            port: 51826,
            device_id: "02:AA:BB:CC:DD:EE".to_string(),
            model: "Totem-Bridge".to_string(),
            config_number: 3,
            state_number: 1,
            feature_flags: 0,
            status_flags: 1,
            category_id: HAP_CATEGORY_BRIDGE,
            protocol_version: "1.1".to_string(),
            setup_id: Some("TOTM".to_string()),
        };

        let txt = ad.txt_records();
        assert_eq!(txt.get("c#").map(String::as_str), Some("3"));
        assert_eq!(txt.get("ci").map(String::as_str), Some("2"));
        assert_eq!(txt.get("ff").map(String::as_str), Some("0"));
        assert_eq!(txt.get("id").map(String::as_str), Some("02:AA:BB:CC:DD:EE"));
        assert_eq!(txt.get("md").map(String::as_str), Some("Totem-Bridge"));
        assert_eq!(txt.get("pv").map(String::as_str), Some("1.1"));
        assert_eq!(txt.get("s#").map(String::as_str), Some("1"));
        assert_eq!(txt.get("sf").map(String::as_str), Some("1"));
        assert!(txt.get("sh").is_some_and(|s| !s.is_empty()));

        let rdata = ad.encode_txt_rdata().unwrap();
        assert!(!rdata.is_empty());

        let mdns_pkt = ad.encode_mdns_announcement(4500).unwrap();
        assert_eq!(&mdns_pkt[2..4], &[0x84, 0x00]); // QR=1, AA=1
        assert_eq!(&mdns_pkt[6..8], &[0x00, 0x03]); // 3 answer RRs
    }
}
