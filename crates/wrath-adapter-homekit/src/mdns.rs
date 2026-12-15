//! Clean-room mDNS `_hap._tcp` TXT record builder and pluggable `Advertiser` trait.
//!
//! Implements HAP R2 Section 6.4 (Table 6-7) Bonjour / DNS-SD service advertisement
//! without requiring external C libraries.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use mdns_sd::{IfKind, ServiceDaemon, ServiceInfo};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha512};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::net::{TcpListener, UdpSocket};

/// Addresses Apple Home can use to reach the bound HAP listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvertisedAddressScope {
    DualStack,
    Ipv4Only,
    Ipv6Only,
    Explicit(IpAddr),
}

/// Bind before publishing so a controller never prefers an unreachable AAAA record.
/// Only the IPv6 wildcard requests dual stack and permits an IPv4 fallback.
pub fn bind_hap_listener(
    bind_addr: SocketAddr,
) -> io::Result<(TcpListener, AdvertisedAddressScope)> {
    let ipv6_wildcard = bind_addr.is_ipv6() && bind_addr.ip().is_unspecified();
    let (socket, scope) = match bind_hap_socket(bind_addr) {
        Err(err) if ipv6_wildcard && ipv6_unavailable(&err) => {
            bind_hap_socket(SocketAddr::from((Ipv4Addr::UNSPECIFIED, bind_addr.port())))?
        }
        result => result?,
    };
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok((TcpListener::from_std(socket.into())?, scope))
}

fn bind_hap_socket(addr: SocketAddr) -> io::Result<(Socket, AdvertisedAddressScope)> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    let scope = match addr.ip() {
        ip if !ip.is_unspecified() => AdvertisedAddressScope::Explicit(ip),
        IpAddr::V4(_) => AdvertisedAddressScope::Ipv4Only,
        IpAddr::V6(_) if socket.set_only_v6(false).is_ok() => AdvertisedAddressScope::DualStack,
        IpAddr::V6(_) => AdvertisedAddressScope::Ipv6Only,
    };
    socket.bind(&addr.into())?;
    Ok((socket, scope))
}

fn ipv6_unavailable(err: &io::Error) -> bool {
    #[cfg(unix)]
    use libc::{EAFNOSUPPORT, EPROTONOSUPPORT};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{
        WSAEAFNOSUPPORT as EAFNOSUPPORT, WSAEPROTONOSUPPORT as EPROTONOSUPPORT,
    };

    #[cfg(any(unix, windows))]
    if matches!(err.raw_os_error(), Some(EAFNOSUPPORT | EPROTONOSUPPORT)) {
        return true;
    }
    err.kind() == io::ErrorKind::AddrNotAvailable
}

/// Standard DNS-SD service type for HAP-IP accessories.
pub const HAP_MDNS_SERVICE_TYPE: &str = "_hap._tcp.local.";

/// HAP Accessory Category Identifier for a Bridge (HAP R2 Table 13-1).
pub const HAP_CATEGORY_BRIDGE: u16 = 2;

/// HAP Accessory Category Identifier for "Other" (HAP R2 Table 13-1).
pub const HAP_CATEGORY_OTHER: u16 = 1;

/// HAP Accessory Category Identifier for a Camera (HAP R2 Table 13-1).
///
/// A camera must be advertised in its own category rather than behind a `ci=2` bridge:
/// Apple Home only offers HomeKit Secure Video, snapshots and streaming to an accessory
/// that advertises itself as a camera.
pub const HAP_CATEGORY_CAMERA: u16 = 17;

/// HAP Accessory Category Identifier for a Doorbell (HAP R2 Table 13-1).
pub const HAP_CATEGORY_DOORBELL: u16 = 18;

/// HAP Accessory Category Identifier for a Television (HAP R2 Table 13-1).
///
/// Like cameras, televisions are expected to be a standalone accessory: the TV service
/// and its linked `Input Source` services only work on an accessory that is itself the
/// television.
pub const HAP_CATEGORY_TELEVISION: u16 = 31;

/// How this HAP-IP server presents itself on the LAN.
///
/// Apple Home treats a bridge and a standalone accessory differently: a `ci=2` bridge is
/// a container whose bridged accessories live at `AID = 2..=149`, while a camera
/// (`ci=17`), doorbell (`ci=18`) or television (`ci=31`) must be **the** accessory at
/// `AID = 1` for its category-specific features to work at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BridgeMode {
    /// Classic HAP bridge: a `ci=2` root accessory at `AID = 1` plus bridged Wrath Things
    /// at `AID = 2..=149`. This is the default and the only mode that can expose more than
    /// one Thing.
    #[default]
    Bridge,
    /// Standalone accessory: exactly one Wrath Thing is projected as the accessory itself
    /// at `AID = 1`, and the mDNS advertisement carries `ci = category` instead of `2`.
    Standalone {
        /// HAP Accessory Category Identifier advertised in the mDNS `ci` TXT key
        /// (for example [`HAP_CATEGORY_CAMERA`], [`HAP_CATEGORY_DOORBELL`] or
        /// [`HAP_CATEGORY_TELEVISION`]).
        category: u16,
    },
}

impl BridgeMode {
    /// Returns the HAP Accessory Category Identifier (`ci`) this mode advertises.
    pub fn category_id(self) -> u16 {
        match self {
            Self::Bridge => HAP_CATEGORY_BRIDGE,
            Self::Standalone { category } => category,
        }
    }

    /// Returns `true` when this mode exposes a single standalone accessory at `AID = 1`.
    pub fn is_standalone(self) -> bool {
        matches!(self, Self::Standalone { .. })
    }

    /// Returns `true` when this mode advertises the bridge category (`ci=2`).
    pub fn is_bridge(self) -> bool {
        matches!(self, Self::Bridge)
    }
}

/// Standard mDNS multicast IPv4 address (`224.0.0.251:5353`).
pub const MDNS_MULTICAST_V4: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);

/// Errors emitted by `Advertiser` implementations.
#[derive(Debug, Error)]
pub enum AdvertiserError {
    #[error("mDNS I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid mDNS label or record: {0}")]
    InvalidRecord(String),

    #[error("mDNS-SD daemon error: {0}")]
    Daemon(String),
}

/// Complete HAP `_hap._tcp` service advertisement descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HapServiceAdvertisement {
    /// Human-readable Bonjour instance name (e.g. `"Wrath Bridge"`).
    pub instance_name: String,
    /// Hostname advertised in the SRV record (e.g. `"wrath-bridge.local."`).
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
    /// Returns `true` when re-publishing `other` immediately after `self` would put
    /// byte-identical PTR/SRV/TXT records on the LAN, i.e. the update is redundant.
    ///
    /// The four fields that actually change at runtime are the pairing status flag
    /// (`sf`, HAP R2 Section 6.4.1 Table 6-7), the configuration number (`c#`), the
    /// advertised TCP `port`, and the accessory `id` (device ID). Every other field is
    /// compared too, so a bridge rename or model change is never silently suppressed.
    pub fn is_redundant_with(&self, other: &HapServiceAdvertisement) -> bool {
        self == other
    }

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
    ///
    /// The Bonjour instance name is encoded as a single DNS label even when it
    /// contains dots (RFC 6763 Section 4.1.1). No `A`/`AAAA` record is included:
    /// this packet is an announcement only, not a complete responder answer.
    pub fn encode_mdns_announcement(&self, ttl_secs: u32) -> Result<Vec<u8>, AdvertiserError> {
        let service_name = HAP_MDNS_SERVICE_TYPE;
        let txt_rdata = self.encode_txt_rdata()?;

        let mut pkt = Vec::with_capacity(256);
        // DNS Header (12 bytes): ID=0, Flags=0x8400 (Response + Authoritative), ANCOUNT=3
        pkt.extend_from_slice(&[0x00, 0x00]); // ID
        pkt.extend_from_slice(&[0x84, 0x00]); // QR=1, AA=1
        pkt.extend_from_slice(&[0x00, 0x00]); // QDCOUNT
        pkt.extend_from_slice(&[0x00, 0x03]); // ANCOUNT = PTR + SRV + TXT
        pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT

        let service_wire = encode_dns_name(service_name)?;
        let instance_wire = encode_service_instance_name(&self.instance_name, service_name)?;

        // 1. PTR record: _hap._tcp.local. -> <instance>._hap._tcp.local.
        push_rr(
            &mut pkt,
            &service_wire,
            12,
            0x0001,
            ttl_secs,
            &instance_wire,
        )?;

        // 2. SRV record: <instance>._hap._tcp.local. -> priority(0) weight(0) port target
        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        srv_rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        srv_rdata.extend_from_slice(&self.port.to_be_bytes());
        srv_rdata.extend_from_slice(&encode_dns_name(&self.host_name)?);
        push_rr(&mut pkt, &instance_wire, 33, 0x8001, ttl_secs, &srv_rdata)?;

        // 3. TXT record: <instance>._hap._tcp.local. -> TXT rdata
        push_rr(&mut pkt, &instance_wire, 16, 0x8001, ttl_secs, &txt_rdata)?;

        Ok(pkt)
    }

    /// Converts this HAP service descriptor into an `mdns_sd::ServiceInfo` suitable for
    /// RFC 6762 / RFC 6763 responder registration.
    ///
    /// When `ips` is empty, enables automatic interface address discovery (`enable_addr_auto()`).
    pub fn to_mdns_service_info(&self, ips: &[IpAddr]) -> Result<ServiceInfo, AdvertiserError> {
        if self.instance_name.trim().is_empty() {
            return Err(AdvertiserError::InvalidRecord(
                "instance_name must be non-empty".to_string(),
            ));
        }
        let host_name = normalize_local_hostname(&self.host_name)?;
        let properties: HashMap<String, String> = self.txt_records().into_iter().collect();

        let info = if ips.is_empty() {
            ServiceInfo::new(
                HAP_MDNS_SERVICE_TYPE,
                &self.instance_name,
                &host_name,
                "",
                self.port,
                properties,
            )
            .map_err(|e| AdvertiserError::InvalidRecord(e.to_string()))?
            .enable_addr_auto()
        } else {
            ServiceInfo::new(
                HAP_MDNS_SERVICE_TYPE,
                &self.instance_name,
                &host_name,
                ips,
                self.port,
                properties,
            )
            .map_err(|e| AdvertiserError::InvalidRecord(e.to_string()))?
        };

        Ok(info)
    }
}

fn normalize_local_hostname(raw: &str) -> Result<String, AdvertiserError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AdvertiserError::InvalidRecord(
            "host_name must be non-empty".to_string(),
        ));
    }
    let with_dot = if trimmed.ends_with('.') {
        trimmed.to_string()
    } else {
        format!("{trimmed}.")
    };
    if with_dot.to_ascii_lowercase().ends_with(".local.") {
        Ok(with_dot)
    } else {
        Ok(format!("{}.local.", with_dot.trim_end_matches('.')))
    }
}

fn encode_dns_labels(labels: &[&str], name: &str) -> Result<Vec<u8>, AdvertiserError> {
    let mut out = Vec::new();
    for label in labels {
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

fn encode_dns_name(name: &str) -> Result<Vec<u8>, AdvertiserError> {
    let trimmed = name.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').collect();
    encode_dns_labels(&labels, name)
}

/// Encodes a DNS-SD Service Instance Name (`<Instance>.<Service>.<Domain>`), keeping
/// `<Instance>` as exactly **one** DNS label.
///
/// RFC 6763 Section 4.1.1 allows any character in `<Instance>` — "including dots" —
/// and requires it to be "stored directly in the DNS as a single DNS label", so
/// splitting the instance name on `'.'` would corrupt the wire name.
/// See <https://www.rfc-editor.org/rfc/rfc6763#section-4.1.1>.
fn encode_service_instance_name(instance: &str, service: &str) -> Result<Vec<u8>, AdvertiserError> {
    let mut labels = vec![instance];
    labels.extend(service.trim_end_matches('.').split('.'));
    encode_dns_labels(&labels, &format!("{instance}.{service}"))
}

fn push_rr(
    pkt: &mut Vec<u8>,
    owner: &[u8],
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
    pkt.extend_from_slice(owner);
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

/// Ergonomic alias for [`InMemoryAdvertiser`] used in unit and integration tests.
pub type MockAdvertiser = InMemoryAdvertiser;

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

    /// Returns the total number of `publish()` calls recorded, including redundant ones.
    ///
    /// Lets tests assert that a no-op refresh does **not** put a new advertisement on the LAN.
    pub fn publish_count(&self) -> usize {
        self.history.read().len()
    }

    /// Returns the `(sf, c#)` TXT pair of every published advertisement in chronological order.
    ///
    /// Convenience for asserting exact live mDNS transitions (HAP R2 Section 6.4.1).
    pub fn txt_transitions(&self) -> Vec<(u8, u32)> {
        self.history
            .read()
            .iter()
            .map(|ad| (ad.status_flags, ad.config_number))
            .collect()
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

/// Diagnostic / test UDP announcer that transmits one RFC 6762/6763 PTR/SRV/TXT packet.
///
/// **This is not a discoverable mDNS responder and does not provide real LAN
/// discovery.** It binds an ephemeral source port, sends a single unsolicited
/// announcement carrying only PTR/SRV/TXT (no `A`/`AAAA` records), never listens for
/// or answers queries, and never re-announces. RFC 6762 Section 6 requires the source
/// port of every mDNS response to be 5353 and tells implementations to "silently
/// ignore any Multicast DNS responses they receive where the source UDP port is not
/// 5353" (<https://www.rfc-editor.org/rfc/rfc6762#section-6>), and Apple Home
/// discovers accessories by *querying* `_hap._tcp.local.` — so nothing that queries
/// will ever learn about a service announced through this type.
///
/// Use it to inspect the exact wire bytes Wrath would put on the LAN, or to feed a
/// test listener. For real discovery use [`MdnsSdAdvertiser`], which runs a full
/// RFC 6762 responder (answers queries, advertises `A`/`AAAA`, re-announces and sends
/// goodbye packets).
pub struct UdpMdnsAdvertiser {
    target: SocketAddr,
    ttl_secs: u32,
    last: RwLock<Option<HapServiceAdvertisement>>,
}

impl UdpMdnsAdvertiser {
    /// Creates a diagnostic announcer targeting the standard IPv4 mDNS multicast
    /// group (`224.0.0.251:5353`).
    ///
    /// The packet is still sent from an ephemeral source port, so receivers following
    /// RFC 6762 Section 6 will ignore it: see the type-level documentation and use
    /// [`MdnsSdAdvertiser`] for real discovery.
    pub fn multicast_v4() -> Self {
        Self {
            target: SocketAddr::V4(MDNS_MULTICAST_V4),
            ttl_secs: 4500,
            last: RwLock::new(None),
        }
    }

    /// Creates a diagnostic announcer targeting a custom UDP address (for example a
    /// loopback test listener).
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

/// Real RFC 6762 / RFC 6763 mDNS responder backend powered by `mdns-sd`.
///
/// Actively responds to LAN DNS-SD queries for `_hap._tcp.local.` (PTR, SRV, TXT,
/// A/AAAA records), handles dynamic TXT updates (such as pairing status `sf` and
/// configuration number `c#` bumps), and transmits goodbye packets on `unpublish()`
/// so iOS Apple Home discovers and tracks Wrath's HomeKit Bridge on a real LAN.
pub struct MdnsSdAdvertiser {
    daemon: ServiceDaemon,
    custom_ips: Vec<IpAddr>,
    active_fullname: Mutex<Option<String>>,
}

impl MdnsSdAdvertiser {
    /// Limit automatic records to the families accepted by the listener.
    pub fn for_scope(scope: AdvertisedAddressScope) -> Result<Self, AdvertiserError> {
        let disabled = match scope {
            AdvertisedAddressScope::DualStack => return Self::new(),
            AdvertisedAddressScope::Explicit(ip) => return Self::with_ips(vec![ip]),
            AdvertisedAddressScope::Ipv4Only => IfKind::IPv6,
            AdvertisedAddressScope::Ipv6Only => IfKind::IPv4,
        };
        let advertiser = Self::new()?;
        // mdns-sd 0.22 processes disable_interface and register on one FIFO.
        // register_service fills automatic addresses from the selected interfaces.
        // https://docs.rs/mdns-sd/0.22.0/src/mdns_sd/service_daemon.rs.html#2641-2647
        advertiser
            .daemon
            .disable_interface(disabled)
            .map_err(|e| AdvertiserError::Daemon(e.to_string()))?;
        Ok(advertiser)
    }

    /// Creates a new RFC 6762 mDNS responder with automatic LAN interface IP detection.
    pub fn new() -> Result<Self, AdvertiserError> {
        Self::with_ips(Vec::new())
    }

    /// Creates a new RFC 6762 mDNS responder advertising explicit interface IP addresses.
    ///
    /// If `ips` is empty, `mdns-sd` automatically discovers and advertises active LAN IPs.
    pub fn with_ips(ips: Vec<IpAddr>) -> Result<Self, AdvertiserError> {
        let daemon = ServiceDaemon::new().map_err(|e| AdvertiserError::Daemon(e.to_string()))?;
        Ok(Self {
            daemon,
            custom_ips: ips,
            active_fullname: Mutex::new(None),
        })
    }

    /// Returns the currently registered DNS-SD service fullname, if published.
    pub fn active_fullname(&self) -> Option<String> {
        self.active_fullname.lock().clone()
    }

    /// Unregisters any active service and shuts down the underlying mDNS responder daemon.
    pub fn shutdown(&self) -> Result<(), AdvertiserError> {
        let prev = self.active_fullname.lock().take();
        if let Some(fullname) = prev {
            if let Ok(rx) = self.daemon.unregister(&fullname) {
                let _ = rx.recv_timeout(Duration::from_millis(500));
            }
        }
        match self.daemon.shutdown() {
            Ok(rx) => {
                let _ = rx.recv_timeout(Duration::from_millis(500));
                Ok(())
            }
            Err(e) => Err(AdvertiserError::Daemon(e.to_string())),
        }
    }
}

impl Drop for MdnsSdAdvertiser {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[async_trait]
impl Advertiser for MdnsSdAdvertiser {
    async fn publish(&self, ad: HapServiceAdvertisement) -> Result<(), AdvertiserError> {
        let info = ad.to_mdns_service_info(&self.custom_ips)?;
        let new_fullname = info.get_fullname().to_string();

        let previous_fullname = {
            let guard = self.active_fullname.lock();
            guard.as_ref().filter(|old| **old != new_fullname).cloned()
        };

        if let Some(old_fullname) = previous_fullname {
            if let Ok(rx) = self.daemon.unregister(&old_fullname) {
                let _ = tokio::time::timeout(Duration::from_millis(500), rx.recv_async()).await;
            }
        }

        self.daemon
            .register(info)
            .map_err(|e| AdvertiserError::Daemon(e.to_string()))?;

        *self.active_fullname.lock() = Some(new_fullname);
        Ok(())
    }

    async fn unpublish(&self) -> Result<(), AdvertiserError> {
        let active = self.active_fullname.lock().take();
        if let Some(fullname) = active {
            let rx = self
                .daemon
                .unregister(&fullname)
                .map_err(|e| AdvertiserError::Daemon(e.to_string()))?;
            let _ = tokio::time::timeout(Duration::from_millis(500), rx.recv_async()).await;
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
            instance_name: "Wrath Bridge".to_string(),
            host_name: "wrath-bridge.local.".to_string(),
            port: 51826,
            device_id: "02:AA:BB:CC:DD:EE".to_string(),
            model: "Wrath-Bridge".to_string(),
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
        assert_eq!(txt.get("md").map(String::as_str), Some("Wrath-Bridge"));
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

    fn test_advertisement() -> HapServiceAdvertisement {
        HapServiceAdvertisement {
            instance_name: "Wrath Bridge".to_string(),
            host_name: "wrath-bridge".to_string(),
            port: 51826,
            device_id: "02:AA:BB:CC:DD:EE".to_string(),
            model: "Wrath-Bridge".to_string(),
            config_number: 7,
            state_number: 1,
            feature_flags: 0,
            status_flags: 1,
            category_id: HAP_CATEGORY_BRIDGE,
            protocol_version: "1.1".to_string(),
            setup_id: Some("TOTM".to_string()),
        }
    }

    #[tokio::test]
    async fn explicit_bind_advertises_just_its_address() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (listener, scope) = bind_hap_listener(SocketAddr::new(ip, 0)).unwrap();
        assert_eq!(listener.local_addr().unwrap().ip(), ip);
        assert_eq!(scope, AdvertisedAddressScope::Explicit(ip));
        let advertiser = MdnsSdAdvertiser::for_scope(scope).unwrap();
        let info = test_advertisement()
            .to_mdns_service_info(&advertiser.custom_ips)
            .unwrap();
        assert!(!info.is_addr_auto());
        assert_eq!(info.get_addresses(), &[ip].into());
    }

    #[cfg(unix)]
    #[test]
    fn ipv6_unavailable_does_not_hide_port_conflicts_or_permissions() {
        for code in [
            libc::EAFNOSUPPORT,
            libc::EPROTONOSUPPORT,
            libc::EADDRNOTAVAIL,
        ] {
            assert!(ipv6_unavailable(&io::Error::from_raw_os_error(code)));
        }
        for code in [libc::EADDRINUSE, libc::EACCES] {
            assert!(!ipv6_unavailable(&io::Error::from_raw_os_error(code)));
        }
    }

    #[test]
    fn automatic_addresses_only_come_from_the_bound_family() {
        for scope in [
            AdvertisedAddressScope::Ipv4Only,
            AdvertisedAddressScope::Ipv6Only,
        ] {
            let advertiser = MdnsSdAdvertiser::for_scope(scope).unwrap();
            let info = test_advertisement()
                .to_mdns_service_info(&advertiser.custom_ips)
                .unwrap();
            assert!(info.is_addr_auto() && info.get_addresses().is_empty());

            // Status goes through the same FIFO as registration. These are the
            // interfaces available to fill automatic A and AAAA records.
            let status = advertiser
                .daemon
                .status()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .unwrap();
            let mdns_sd::DaemonStatus::Running(state) = status else {
                panic!("mDNS daemon stopped");
            };
            let interfaces = state.enabled_intfs();
            if scope == AdvertisedAddressScope::Ipv4Only {
                assert!(interfaces.iter().any(|i| i.ipv4().is_some()));
                assert!(interfaces.iter().all(|i| i.ipv6().is_none()));
            } else {
                assert!(interfaces.iter().all(|i| i.ipv4().is_none()));
            }
        }
    }

    #[tokio::test]
    async fn ipv4_discovery_resolves_only_an_a_record_on_loopback() {
        let advertiser = MdnsSdAdvertiser::for_scope(AdvertisedAddressScope::Ipv4Only).unwrap();
        // Keep the test service on loopback without changing the family filter.
        advertiser
            .daemon
            .disable_interface(IfKind::Predicate(mdns_sd::IfPredicate::new(|i| {
                !i.is_loopback()
            })))
            .unwrap();
        let mut ad = test_advertisement();
        ad.host_name = "wrath-test-ipv4-only.local.".into();
        ad.instance_name = "Wrath Test IPv4".into();
        let events = advertiser.daemon.browse(HAP_MDNS_SERVICE_TYPE).unwrap();
        advertiser.publish(ad).await.unwrap();
        let fullname = advertiser.active_fullname().unwrap();
        let resolved = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let mdns_sd::ServiceEvent::ServiceResolved(service) =
                    events.recv_async().await.unwrap()
                {
                    if service.get_fullname() == fullname {
                        break service;
                    }
                }
            }
        })
        .await
        .expect("resolve loopback advertisement");
        assert!(!resolved.get_addresses().is_empty());
        assert!(resolved
            .get_addresses()
            .iter()
            .all(|ip| ip.is_ipv4() && ip.is_loopback()));
    }

    #[test]
    fn converts_hap_advertisement_to_mdns_sd_service_info() {
        let ad = test_advertisement();
        let explicit_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let info = ad.to_mdns_service_info(&[explicit_ip]).unwrap();
        assert_eq!(info.get_type(), HAP_MDNS_SERVICE_TYPE);
        assert_eq!(info.get_fullname(), "Wrath Bridge._hap._tcp.local.");
        assert_eq!(info.get_hostname(), "wrath-bridge.local.");
        assert_eq!(info.get_port(), 51826);
        assert!(info.get_addresses().contains(&explicit_ip));
        assert_eq!(info.get_property_val_str("c#"), Some("7"));
        assert_eq!(info.get_property_val_str("ci"), Some("2"));
        assert_eq!(info.get_property_val_str("id"), Some("02:AA:BB:CC:DD:EE"));
        assert_eq!(info.get_property_val_str("sf"), Some("1"));
        assert!(info.get_property_val_str("sh").is_some());

        // Auto-address mode also constructs cleanly.
        let auto_info = ad.to_mdns_service_info(&[]).unwrap();
        assert_eq!(auto_info.get_fullname(), "Wrath Bridge._hap._tcp.local.");
    }

    #[tokio::test]
    async fn mdns_sd_advertiser_publishes_updates_and_unpublishes() {
        let advertiser = match MdnsSdAdvertiser::with_ips(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) {
            Ok(adv) => adv,
            Err(err) => {
                eprintln!("skipping live MdnsSdAdvertiser socket test in restricted env: {err}");
                return;
            }
        };

        let mut ad = HapServiceAdvertisement {
            instance_name: "Wrath Test Bridge".to_string(),
            host_name: "wrath-test-bridge.local.".to_string(),
            port: 51827,
            device_id: "02:11:22:33:44:55".to_string(),
            model: "Wrath-Bridge".to_string(),
            config_number: 1,
            state_number: 1,
            feature_flags: 0,
            status_flags: 1,
            category_id: HAP_CATEGORY_BRIDGE,
            protocol_version: "1.1".to_string(),
            setup_id: Some("TEST".to_string()),
        };

        advertiser.publish(ad.clone()).await.unwrap();
        assert_eq!(
            advertiser.active_fullname().as_deref(),
            Some("Wrath Test Bridge._hap._tcp.local.")
        );

        // Update TXT record in place (paired sf=0, bumped c#=2).
        ad.config_number = 2;
        ad.status_flags = 0;
        advertiser.publish(ad).await.unwrap();
        assert_eq!(
            advertiser.active_fullname().as_deref(),
            Some("Wrath Test Bridge._hap._tcp.local.")
        );

        advertiser.unpublish().await.unwrap();
        assert!(advertiser.active_fullname().is_none());
    }

    #[test]
    fn redundancy_check_detects_sf_and_config_number_changes() {
        let base = HapServiceAdvertisement {
            instance_name: "Wrath Bridge".to_string(),
            host_name: "wrath-bridge.local.".to_string(),
            port: 51826,
            device_id: "02:AA:BB:CC:DD:EE".to_string(),
            model: "Wrath-Bridge".to_string(),
            config_number: 1,
            state_number: 1,
            feature_flags: 0,
            status_flags: 1,
            category_id: HAP_CATEGORY_BRIDGE,
            protocol_version: "1.1".to_string(),
            setup_id: Some("TOTM".to_string()),
        };

        assert!(base.is_redundant_with(&base.clone()));

        let mut paired = base.clone();
        paired.status_flags = 0;
        assert!(!base.is_redundant_with(&paired));

        let mut bumped = base.clone();
        bumped.config_number = 2;
        assert!(!base.is_redundant_with(&bumped));

        let mut moved = base.clone();
        moved.port = 51827;
        assert!(!base.is_redundant_with(&moved));

        let mut renamed = base.clone();
        renamed.device_id = "02:AA:BB:CC:DD:EF".to_string();
        assert!(!base.is_redundant_with(&renamed));
    }

    #[tokio::test]
    async fn in_memory_advertiser_records_publish_count_and_txt_transitions() {
        let advertiser = InMemoryAdvertiser::new();
        assert_eq!(advertiser.publish_count(), 0);
        assert!(advertiser.txt_transitions().is_empty());

        let mut ad = HapServiceAdvertisement {
            instance_name: "Wrath Bridge".to_string(),
            host_name: "wrath-bridge.local.".to_string(),
            port: 51826,
            device_id: "02:AA:BB:CC:DD:EE".to_string(),
            model: "Wrath-Bridge".to_string(),
            config_number: 1,
            state_number: 1,
            feature_flags: 0,
            status_flags: 1,
            category_id: HAP_CATEGORY_BRIDGE,
            protocol_version: "1.1".to_string(),
            setup_id: Some("TOTM".to_string()),
        };

        advertiser.publish(ad.clone()).await.unwrap();
        ad.status_flags = 0;
        advertiser.publish(ad.clone()).await.unwrap();
        ad.config_number = 2;
        advertiser.publish(ad).await.unwrap();

        assert_eq!(advertiser.publish_count(), 3);
        assert_eq!(advertiser.txt_transitions(), vec![(1, 1), (0, 1), (0, 2)]);

        advertiser.unpublish().await.unwrap();
        assert!(advertiser.is_unpublished());
        assert_eq!(advertiser.publish_count(), 3);
    }

    fn dotted_instance_ad() -> HapServiceAdvertisement {
        HapServiceAdvertisement {
            instance_name: "Living Room.Lamp".to_string(),
            host_name: "wrath-bridge.local.".to_string(),
            port: 51826,
            device_id: "02:AA:BB:CC:DD:EE".to_string(),
            model: "Wrath-Bridge".to_string(),
            config_number: 1,
            state_number: 1,
            feature_flags: 0,
            status_flags: 1,
            category_id: HAP_CATEGORY_BRIDGE,
            protocol_version: "1.1".to_string(),
            setup_id: None,
        }
    }

    #[test]
    fn instance_name_with_dots_is_encoded_as_one_dns_label() {
        // RFC 6763 Section 4.1.1: <Instance> may contain dots and is stored as a
        // single DNS label, so splitting it on '.' would corrupt the wire name.
        let wire = encode_service_instance_name("Living Room.Lamp", HAP_MDNS_SERVICE_TYPE)
            .expect("instance name encodes");
        let mut expected = Vec::new();
        expected.push(16u8);
        expected.extend_from_slice(b"Living Room.Lamp");
        expected.extend_from_slice(&[4, b'_', b'h', b'a', b'p', 4, b'_', b't', b'c', b'p', 5]);
        expected.extend_from_slice(b"local");
        expected.push(0);
        assert_eq!(wire, expected);

        // A dot-free instance name encodes exactly as before.
        assert_eq!(
            encode_service_instance_name("Wrath Bridge", HAP_MDNS_SERVICE_TYPE)
                .expect("instance name encodes"),
            encode_dns_name("Wrath Bridge._hap._tcp.local.").expect("legacy encoding")
        );
    }

    #[test]
    fn announcement_uses_the_single_label_instance_name_for_ptr_srv_and_txt() {
        let ad = dotted_instance_ad();
        let pkt = ad.encode_mdns_announcement(4500).expect("announcement");
        assert_eq!(&pkt[6..8], &[0x00, 0x03], "3 answer RRs");

        let instance_wire =
            encode_service_instance_name(&ad.instance_name, HAP_MDNS_SERVICE_TYPE).unwrap();
        // PTR rdata, plus the SRV and TXT owner names, all carry the single label.
        assert_eq!(
            pkt.windows(instance_wire.len())
                .filter(|window| *window == instance_wire.as_slice())
                .count(),
            3,
            "PTR rdata, SRV owner and TXT owner must all use the one-label instance name"
        );
    }

    #[test]
    fn instance_name_longer_than_one_dns_label_is_rejected() {
        let too_long = "x".repeat(64);
        let error = encode_service_instance_name(&too_long, HAP_MDNS_SERVICE_TYPE)
            .expect_err("a 64-byte instance label exceeds the 63-byte DNS label limit");
        assert!(matches!(error, AdvertiserError::InvalidRecord(_)));

        let mut ad = dotted_instance_ad();
        ad.instance_name = too_long;
        assert!(ad.encode_mdns_announcement(4500).is_err());
        assert!(ad.encode_mdns_announcement(0).is_err());
    }

    #[test]
    fn bridge_mode_maps_to_the_advertised_category() {
        assert_eq!(BridgeMode::default(), BridgeMode::Bridge);
        assert_eq!(BridgeMode::Bridge.category_id(), HAP_CATEGORY_BRIDGE);
        assert!(BridgeMode::Bridge.is_bridge());
        assert!(!BridgeMode::Bridge.is_standalone());

        for (category, expected) in [
            (HAP_CATEGORY_CAMERA, 17u16),
            (HAP_CATEGORY_DOORBELL, 18),
            (HAP_CATEGORY_TELEVISION, 31),
        ] {
            let mode = BridgeMode::Standalone { category };
            assert_eq!(mode.category_id(), expected);
            assert!(mode.is_standalone());
            assert!(!mode.is_bridge());
        }
    }

    #[test]
    fn a_standalone_advertisement_carries_its_own_category() {
        let mut ad = dotted_instance_ad();
        ad.category_id = BridgeMode::Standalone {
            category: HAP_CATEGORY_CAMERA,
        }
        .category_id();
        let txt = ad.txt_records();
        assert_eq!(txt.get("ci").map(String::as_str), Some("17"));
        assert!(ad.encode_txt_rdata().is_ok());
    }
}
